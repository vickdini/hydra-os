#!/bin/bash
# usb-stall-test.sh [READ_BPS WRITE_BPS]: USB input while a USB disk works (wave 17, group 17-B).
# Runs in WSL as root (like scratch/suite_kvm.sh): boots this tree's ISO into the KDE desktop on
# an overlay of the pool with QEMU's xHCI, usb-tablet and a 1 GiB usb-storage stick
# (FAT32 partition; QEMU throttles it to READ_BPS/WRITE_BPS, default 8 MB/s and 3 MB/s, a
# cheap stick). Input reaches /dev/input/event* only while the desktop owns the screen, so the
# test logs in, starts tests/linux/usblat.c (esp/bin/usblat.elf) in the background from the
# console (Ctrl+Alt+F1) and goes back to the desktop (Ctrl+Alt+F2). tools/usbdrives/usbmove.py
# moves the tablet every 20 ms through QMP; usblat measures the gaps between its reports:
# 30 s idle, 30 s while /dev/sdb is read, 30 s while it is written. Then the USB driver's
# answers are checked (no "[service] call to 0x25/0x27 ... no reply").
# Output: scratch/usbstall.log (serial log), a summary and USB-STALL-TEST OK|FAIL on stdout.
# Measured (wave 17, 8/3 MB/s): read max gap 787 -> 221 ms, write 1050 -> 40 ms; with a
# 2 MB/s / 150 kB/s stick: read 1581 -> 40 ms, write 13774 -> 41 ms.
# TEST=fat: instead, in the Hydra shell, tests/linux/fatbench.c (esp/bin/fatbench.elf): FAT
# through fusefat against the raw stick (64 MiB; FATMIB=N for another size).
# ISO=PATH: another boot ISO.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
TAG=$(basename "$TREE" | tr -d -c 'a-z0-9')usb
RB=${1:-8000000}; WB=${2:-3000000}
D=$R/tmp/$TAG
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
mkdir -p $R/mnt/d $R/mnt/c $R/mnt/e
for m in d c e; do mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
mkdir -p $D; rm -f $D/vm.log $D/qmp.sock $D/harness.txt
cp ${ISO:-$TREE/dist/x86_64/kernel.iso} $D/kernel.iso
# The stick: MBR, one FAT32 partition
S=$D/stick.img
rm -f $S; truncate -s 1024M $S
echo "label: dos
,,c" | sfdisk -q $S
L=$(losetup -f --show -o $((2048*512)) --sizelimit $(( (1024*2048-2048)*512 )) $S)
mkfs.vfat -F 32 -n HYDRASTK $L >/dev/null; losetup -d $L
chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2
# (no usb-kbd: QEMU would send the test's keys to it instead of the PS/2 keyboard)
USB="-qmp unix:/tmp/$TAG/qmp.sock,server,nowait -device qemu-xhci,id=xhci -device usb-tablet,bus=xhci.0,id=utab -drive if=none,id=stk,format=raw,file=/tmp/$TAG/stick.img,throttling.bps-read=$RB,throttling.bps-write=$WB -device usb-storage,bus=xhci.0,drive=stk,id=stick,removable=on"
RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso HYDRA_QEMU_EXTRA='$USB' timeout 1200 python3 tools/hydra_run.py --accel kvm --smp 2 --shared-host --disk /root/pool/$TAG.qcow2 --log /tmp/$TAG/vm.log"
if [ "$TEST" = fat ]; then
GO="linux chroot /ubuntu /usr/bin/bash -c 'cd /tmp;cat fatbench.elf>fatbench;chmod 755 fatbench;echo hydra|sudo -S ./fatbench /dev/sdb /dev/sdb1 /mnt/fb ${FATMIB:-64};echo USBLAT-END;echo hydra|sudo -S /sbin/poweroff -f'"
chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN --wait 600 --prompt 'hydra:/bin\$' --until 'Powering off|CPU EXCEPTION|KERNEL PANIC' 'cd /bin' 'cp /bin/fatbench.elf /ubuntu/tmp/fatbench.elf' \"$GO\" > /tmp/$TAG/harness.txt 2>&1"
else
(chroot $R python3 $TREE/tools/usbdrives/usbmove.py /tmp/$TAG/qmp.sock 150 20 /tmp/$TAG/vm.log USBLAT-GO > $D/move.txt 2>&1 &)
# usblat waits 20 s (back to the desktop), then idle, read and write phases of 30 s each; the
# write phase writes the stick from 600 MiB on (behind the few files of the FAT)
START="linux chroot /ubuntu /usr/bin/bash -c 'cd /var/tmp;cat usblat.elf>usblat;chmod 755 usblat;echo hydra|sudo -S setsid ./usblat 30 abs all /dev/sdb 600 20 >/var/tmp/usblat.out 2>&1 &sleep 3;echo USBLAT-GO'"
SHOW="linux chroot /ubuntu /usr/bin/bash -c 'cat /var/tmp/usblat.out;echo USBLAT-END;echo hydra|sudo -S /sbin/poweroff -f'"
chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN --no-cancel --wait 120 --until 'Powering off|CPU EXCEPTION|KERNEL PANIC' '~150' '%shift' '~2' '@hydra' '%ret' '~90' '%ctrl-alt-f1' '~4' '@hydra' '~2' '@hydra' '~4' '@cp /bin/usblat.elf /ubuntu/var/tmp/usblat.elf' '~3' \"@$START\" '~6' '%ctrl-alt-f2' '~125' '%ctrl-alt-f1' '~40' \"@$SHOW\" > /tmp/$TAG/harness.txt 2>&1"
fi
sleep 2
rm -f $R/root/pool/$TAG.qcow2 $S
mkdir -p $TREE/scratch; cp $D/vm.log $TREE/scratch/usbstall.log
LOGT=$(tr -d '\000\r' < $D/vm.log)
echo "$LOGT" | grep -aE '^USBLAT|^USBLOAD|^usblat:|^FATBENCH|^fatbench'
echo "no-reply calls to the USB driver: $(echo "$LOGT" | grep -acE 'call to 0x2[57] .*no reply')"
echo "handoff expired: $(echo "$LOGT" | grep -ac '\[handoff\] expired')  exceptions/panics: $(echo "$LOGT" | grep -acE 'CPU EXCEPTION|PANIC')"
cat $D/move.txt
# The verdict (latency test): three phases measured, no gap over 1 s, no call without a reply
if [ "$TEST" != fat ]; then
    N=$(echo "$LOGT" | grep -acE '^USBLAT (idle|read|write) reports')
    BIG=$(echo "$LOGT" | grep -aE '^USBLAT (idle|read|write) reports' | awk '$NF != 0' | wc -l)
    NR=$(echo "$LOGT" | grep -acE 'call to 0x2[57] .*no reply')
    if [ "$N" = 3 ] && [ "$BIG" = 0 ] && [ "$NR" = 0 ]; then echo "USB-STALL-TEST OK"; else echo "USB-STALL-TEST FAIL (phases $N, phases with gaps over 1 s $BIG, calls without reply $NR)"; fi
fi
