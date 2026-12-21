#!/bin/bash
# usb-speed-test.sh [slow|fast] [MIB]: USB stick speed in a VM (wave 23, group 23-U). Runs in WSL
# as root (like scratch/suite_kvm.sh). Boots this tree's ISO into the Hydra shell on an overlay
# of the pool with QEMU's xHCI and a 3.8 GB usb-storage stick (a sparse raw file), fetches
# tools/usbdrives/speed-check.sh over QEMU's user network and runs it as root in the Ubuntu
# root: dd direct / fsync / read, 512-byte writes, mkfs.fat -F32 -v -I (GParted's command), a
# MIB (default 200) file onto FAT32 and exFAT and back.
#   slow (default): the stick's file throttled like a cheap USB 2 stick: 250 requests/s
#                   (4 ms each), 12 MB/s written, 30 MB/s read
#   fast:           no throttle (what the request path itself costs)
# DEB=PATH: a fusefat package installed first (dpkg -i, as install-usb-drives.sh --deb does), e.g.
# Hydra's hydra4 build (tools/usbdrives/fusefat/build-fusefat.sh).
# Output: scratch/usbspeed-<mode>.log (serial log), the SPEED lines and the kernel's
# "[blockdev] ... closed after writing" lines.
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/../.." && pwd)
MODE=${1:-slow}
MIB=${2:-200}
TAG=$(basename "$TREE" | tr -d -c 'a-z0-9')speed
D=$R/tmp/$TAG
PORT=${PORT:-18941}
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
for m in d c e; do mkdir -p $R/mnt/$m; mountpoint -q $R/mnt/$m || mount --bind /mnt/$m $R/mnt/$m; done
rm -rf $D; mkdir -p $D/www
cp ${ISO:-$TREE/dist/x86_64/kernel.iso} $D/kernel.iso
tr -d '\r' < $TREE/tools/usbdrives/speed-check.sh > $D/www/speed-check.sh
PRE=""
if [ -n "${DEB:-}" ]; then
    cp "$DEB" $D/www/ff.deb
    PRE="curl -s http://10.0.2.2:$PORT/ff.deb -o /tmp/ff.deb;echo hydra|sudo -S dpkg -i /tmp/ff.deb|tail -1;"
fi
truncate -s 3800M $D/stick.img
THR=""
[ "$MODE" = slow ] && THR=",throttling.iops-total=250,throttling.iops-size=131072,throttling.bps-write=12000000,throttling.bps-read=30000000"
rm -f $R/root/pool/$TAG.qcow2
chroot $R qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/$TAG.qcow2
chroot $R bash -c "cd /tmp/$TAG/www && exec python3 -m http.server $PORT --bind 127.0.0.1" > $D/http.log 2>&1 &
HTTP=$!
USB="-device qemu-xhci,id=xhci -drive if=none,id=stk,format=raw,cache=none,aio=threads,file=/tmp/$TAG/stick.img$THR -device usb-storage,bus=xhci.0,drive=stk,id=stick,removable=on,serial=HYDRASPEED01"
RUN="cd $TREE && HYDRA_ISO=/tmp/$TAG/kernel.iso HYDRA_QEMU_EXTRA='$USB' timeout 3000 python3 tools/hydra_run.py --accel kvm --smp 2 --shared-host --disk /root/pool/$TAG.qcow2 --log /tmp/$TAG/vm.log --wait 2400 --until '\nSPEED-CHECK (done|no|sfdisk)|CPU EXCEPTION|KERNEL PANIC'"
C="linux chroot /ubuntu /usr/bin/bash -c '${PRE}curl -s http://10.0.2.2:$PORT/speed-check.sh -o /tmp/sc.sh;echo hydra|sudo -S bash /tmp/sc.sh - HYDRASPEED01 $MIB'"
chroot $R /usr/local/bin/vmslot /bin/bash -c "$RUN $(printf '%q' "$C") > /tmp/$TAG/harness.txt 2>&1"
kill $HTTP 2>/dev/null
mkdir -p $TREE/scratch; cp $D/vm.log $TREE/scratch/usbspeed-$MODE.log
rm -f $R/root/pool/$TAG.qcow2; rm -rf $D
tr -d '\000\r' < $TREE/scratch/usbspeed-$MODE.log | grep -aE '^SPEED|\[blockdev\].*closed after|CPU EXCEPTION|PANIC' | cut -c1-220
