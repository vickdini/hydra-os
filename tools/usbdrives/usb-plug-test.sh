#!/bin/bash
# usb-plug-test.sh: USB sticks plugged in and out while the pointer moves (wave 18, group 18-B).
# Runs in WSL as root (like scratch/suite_kvm.sh). Boots this tree's ISO into the KDE desktop on
# an overlay of the pool with QEMU's xHCI and usb-tablet and no stick; logs in, starts
# tests/linux/usblat.c (esp/bin/usblat.elf) from the console in the background and goes back to
# the desktop. tools/usbdrives/usbmove.py moves the tablet every 20 ms; usblat measures the gaps
# between its reports for 130 s while tools/usbdrives/usbplug.py plugs sticks in and out:
#   SLOWA  an MBR stick whose one partition holds a disk image with its own DOS partition
#          table and no file system (the NUC's stick of 2026-12-18), reads throttled to 64 kB/s
#   FATB   an MBR stick with a FAT32 partition
# in the order SLOWA (40 s), FATB (35 s), SLOWA (30 s). With SLOW=MS (default 20000; 0: off)
# QEMU's fw_cfg opt/hydra/usb-test gives usb-driver `slowsetup=MS`: every stick's set-up then
# takes that much longer, as the NUC's stick did (its first commands went unanswered).
# Checks: no "[service] call to ... no reply", no late supervisor sweep ("[supervisor] sweep
# N ms after the last", "[watchdog] unhealthy"), no "[handoff] expired", three sticks plugged in
# and removed, the largest pointer gap under 500 ms.
# Output: scratch/usbplug.log (serial log), a summary and USB-PLUG-TEST OK|FAIL on stdout.
# ISO=PATH: another boot ISO. NOPLUG=1: no sticks (the desktop's own gaps and sweeps).
# The largest pointer gaps are listed with the second of usblat's measurement they ended in;
# the plugs start about 2-4 s into it (usbplug's times).
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=$(basename "$TREE" | tr -d -c 'a-z0-9')plug
SLOW=${SLOW:-20000}
D=$R/tmp/$TAG
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
mkdir -p $R/mnt/d $R/mnt/c $R/mnt/e
for m in d c e; do mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
mkdir -p $D; rm -f $D/vm.log $D/qmp.sock $D/plug.sock $D/harness.txt
cp ${ISO:-$TREE/dist/x86_64/kernel.iso} $D/kernel.iso
# The NUC's stick: MBR, one partition holding a DOS-partitioned image without a file system
N=$D/nested.img
rm -f $N $D/inner.img; truncate -s 512M $N
echo "label: dos
,,83" | sfdisk -q $N
truncate -s $(( (512*2048-2048)*512 )) $D/inner.img
echo "label: dos
label-id: 0x588536d5
,64M,83
,,83" | sfdisk -q $D/inner.img
dd if=$D/inner.img of=$N bs=1M seek=1 conv=notrunc status=none; rm -f $D/inner.img
# A FAT32 stick
S=$D/fat.img
rm -f $S; truncate -s 512M $S
echo "label: dos
,,c" | sfdisk -q $S
L=$(losetup -f --show -o $((2048*512)) --sizelimit $(( (512*2048-2048)*512 )) $S)
mkfs.vfat -F 32 -n HYDRAFAT $L >/dev/null; losetup -d $L
chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2
FW=""
[ "$SLOW" != 0 ] && FW="-fw_cfg name=opt/hydra/usb-test,string=slowsetup=$SLOW"
USB="-qmp unix:/tmp/$TAG/qmp.sock,server,nowait -qmp unix:/tmp/$TAG/plug.sock,server,nowait -device qemu-xhci,id=xhci -device usb-tablet,bus=xhci.0,id=utab $FW"
RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso HYDRA_QEMU_EXTRA='$USB' timeout 1200 python3 tools/hydra_run.py --accel kvm --smp 2 --shared-host --disk /root/pool/$TAG.qcow2 --log /tmp/$TAG/vm.log"
TH="throttling.bps-read=65536"
STEPS="plug:SLOWA:/tmp/$TAG/nested.img:$TH wait:40 unplug:SLOWA wait:5 plug:FATB:/tmp/$TAG/fat.img wait:35 unplug:FATB wait:5 plug:SLOWA:/tmp/$TAG/nested.img:$TH wait:30 unplug:SLOWA wait:3"
# NOPLUG=1: the same run without sticks (what the desktop does by itself meanwhile)
[ -n "$NOPLUG" ] && STEPS="wait:118"
(chroot $R python3 $TREE/tools/usbdrives/usbmove.py /tmp/$TAG/qmp.sock 200 20 /tmp/$TAG/vm.log USBLAT-GO > $D/move.txt 2>&1 &)
(chroot $R python3 $TREE/tools/usbdrives/usbplug.py /tmp/$TAG/plug.sock /tmp/$TAG/vm.log USBLAT-GO 25 $STEPS > $D/plug.txt 2>&1 &)
# usblat: 20 s to get back to the desktop, then 130 s of gaps (the plugs run from 25 s to ~145 s)
START="linux chroot /ubuntu /usr/bin/bash -c 'cd /var/tmp;cat usblat.elf>usblat;chmod 755 usblat;echo hydra|sudo -S setsid ./usblat 130 abs idle none 0 20 >/var/tmp/usblat.out 2>&1 &sleep 3;echo USBLAT-GO'"
SHOW="linux chroot /ubuntu /usr/bin/bash -c 'cat /var/tmp/usblat.out;lsblk -o NAME,TRAN,SIZE,FSTYPE,PTTYPE;echo USBLAT-END;echo hydra|sudo -S /sbin/poweroff -f'"
chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN --no-cancel --wait 120 --until 'Powering off|CPU EXCEPTION|KERNEL PANIC' '~150' '%shift' '~2' '@hydra' '%ret' '~90' '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4' '@cp /bin/usblat.elf /ubuntu/var/tmp/usblat.elf' '~3' \"@$START\" '~6' '%ctrl-alt-f2' '~200' '%ctrl-alt-f1' '~4' \"@$SHOW\" > /tmp/$TAG/harness.txt 2>&1"
sleep 2
rm -f $R/root/pool/$TAG.qcow2 $N $S
mkdir -p $TREE/scratch; cp $D/vm.log $TREE/scratch/usbplug.log
LOGT=$(tr -d '\000\r' < $D/vm.log)
echo "$LOGT" | grep -aE '^USBLAT|^usblat:|\[disks\] sd[b-z]|\[hotplug\] block|\[service\] call|\[supervisor\] sweep|\[watchdog\]|\[handoff\] expired|test: the set-up|USB disk [0-9]+:' | cut -c1-200
cat $D/plug.txt $D/move.txt
NR=$(echo "$LOGT" | grep -acE '\[service\] call to .*no reply')
SW=$(echo "$LOGT" | grep -acE '\[supervisor\] sweep [0-9]+ ms after|\[watchdog\] unhealthy')
HO=$(echo "$LOGT" | grep -ac '\[handoff\] expired')
PL=$(echo "$LOGT" | grep -acE '\[disks\] sd[b-z]: .* plugged in')
RM=$(echo "$LOGT" | grep -acE '\[disks\] sd[b-z]: .* removed')
MAX=$(echo "$LOGT" | grep -aE '^USBLAT idle reports' | sed -E 's/.* max ([0-9.]+).*/\1/' | head -1)
echo "no-reply calls $NR, late sweeps $SW, expired hand-offs $HO, sticks plugged in $PL removed $RM, largest pointer gap ${MAX:-none} ms"
NS=3; [ -n "$NOPLUG" ] && NS=0
if [ "$NR" = 0 ] && [ "$SW" = 0 ] && [ "$HO" = 0 ] && [ "$PL" = $NS ] && [ "$RM" = $NS ] && [ -n "$MAX" ] && awk "BEGIN{exit !($MAX < 500)}"; then
    echo "USB-PLUG-TEST OK"
else
    echo "USB-PLUG-TEST FAIL"
fi
