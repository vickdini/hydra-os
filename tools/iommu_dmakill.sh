#!/bin/bash
# wave13 13-C IOMMU testbench (tools/iommu_dmakill.sh; run in WSL as root): kill each DMA driver during DMA under --iommu (twice within 30 s),
# with `iommu status` (pages per domain) and `iommu faults` around it; then the rogue-DMA
# test. Usage: dmakill.sh NAME "EXTRA HARNESS ARGS"
R=/opt/u2604
TREE=$(cd "$(dirname "$0")/.." && pwd)
NAME=${1:-dk}; XARGS=$2
mountpoint -q $R/proc || mount -t proc proc $R/proc
for m in sys dev dev/pts; do mountpoint -q $R/$m || mount --bind /$m $R/$m; done
mkdir -p $R/mnt/e; mountpoint -q $R/mnt/e || mount --bind /mnt/e $R/mnt/e
mkdir -p $R/tmp/os90; cp $TREE/dist/x86_64/kernel.iso $R/tmp/os90/kernel-$NAME.iso
L='linux chroot /ubuntu /usr/bin/bash -c'
DD="$L '(setsid dd if=\$(ls -S /usr/lib/x86_64-linux-gnu/*.so* | head -1) of=/dev/null bs=64k > /tmp/dd.out 2>&1 &); sleep 1; echo DD-STARTED'"
PING="$L '(setsid ping -i 0.002 -c 6000 10.0.2.2 > /tmp/ping.out 2>&1 &); sleep 1; echo PING-STARTED'"
SND="$L '(setsid speaker-test -D hw:0,0 -c 2 -t sine -l 4 > /tmp/snd.out 2>&1 &); sleep 2; echo SND-STARTED'"
steps=( "iommu status" "~2" )
for d in "net_driver|$PING" "ahci_driver|$DD" "usb_driver|" "sound_driver|$SND"; do
  drv=${d%%|*}; load=${d#*|}
  steps+=( "echo ==== $drv" )
  [ -n "$load" ] && steps+=( "$load" "~4" )
  [ "$drv" = usb_driver ] && steps+=( "%a" "%b" "%c" "%ret" )
  steps+=( "service kill $drv" "~3" "%a" "%ret" "~7" "iommu status" "service kill $drv" "~3" "%b" "%ret" "~12" "iommu status" "iommu faults" "service list" "~2" )
done
steps+=( "$L 'tail -2 /tmp/dd.out; tail -2 /tmp/ping.out; tail -3 /tmp/snd.out; echo LOADS-END'" "~5" "iommu dmatest" "~5" "iommu status" "iommu faults" "~2" )
CMDS=""; for c in "${steps[@]}"; do CMDS="$CMDS $(printf '%q' "$c")"; done
timeout 900 chroot $R /usr/local/bin/vmslot /bin/bash -c "cd $TREE && export HYDRA_ISO=/tmp/os90/kernel-$NAME.iso HYDRA_QEMU_EXTRA='-device intel-hda -device hda-duplex,audiodev=snd0 -audiodev none,id=snd0' && rm -f /root/pool/os90-$NAME.qcow2 && qemu-img create -q -f qcow2 -F qcow2 -b /root/pool/hydrapool.qcow2 /root/pool/os90-$NAME.qcow2 && timeout 840 python3 tools/hydra_run.py --shared-host --smp 2 --accel kvm --iommu --iommu-test --usb --disk /root/pool/os90-$NAME.qcow2 --log /tmp/os90/$NAME.log --boot-wait 240 --wait 120 $XARGS $CMDS > /tmp/os90/$NAME.harness.txt 2>&1; echo harness rc=\$?"
rm -f $R/root/pool/os90-$NAME.qcow2 $R/tmp/os90/kernel-$NAME.iso
cp $R/tmp/os90/$NAME.log $R/tmp/os90/$NAME.harness.txt $TREE/scratch/ 2>/dev/null
